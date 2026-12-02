use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PnsError {
    #[error("Invalid Ed25519 public key")]
    InvalidPublicKey,
    #[error("Invalid digital signature")]
    InvalidSignature,
    #[error("Insufficient Proof-of-Work difficulty")]
    InsufficientProofOfWork,
    #[error("Unauthorized key attempted to update handle owned by another identity")]
    OwnershipHijackAttempt,
    #[error("Update sequence or timestamp is stale")]
    StaleUpdate,
    #[error("PoW nonce does not match original genesis registration")]
    InvalidNonce,
    #[error("Signing key public key does not match claim owner")]
    UnauthorizedKey,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct HandleClaim {
    /// Human-readable sovereign alias (e.g. "alice")
    pub handle: String,
    /// Ed25519 public key of the handle's sovereign owner
    pub owner_pubkey: [u8; 32],
    /// Proof-of-Work nonce satisfying leading zero requirement on genesis
    pub nonce: u64,
    /// BLAKE3 CID of the active root content block (site payload)
    pub hash: [u8; 32],
    /// Monotonically increasing sequence number for updates
    pub sequence: u64,
    /// Unix timestamp in seconds
    pub timestamp: u64,
    /// Ed25519 digital signature over the claim digest by owner_pubkey
    #[serde(with = "pirate_block::sig_bytes")]
    pub signature: [u8; 64],
}

impl HandleClaim {
    /// SHA256 digest of the canonical fields signed by the owner
    pub fn signature_digest(
        handle: &str,
        owner_pubkey: &[u8; 32],
        nonce: u64,
        hash: &[u8; 32],
        sequence: u64,
        timestamp: u64,
    ) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"PIRATE_PNS_SIGNED_CLAIM_V1:");
        hasher.update(handle.as_bytes());
        hasher.update(owner_pubkey);
        hasher.update(nonce.to_le_bytes());
        hasher.update(hash);
        hasher.update(sequence.to_le_bytes());
        hasher.update(timestamp.to_le_bytes());
        hasher.finalize().into()
    }

    /// Verifies that the PoW nonce satisfies the required leading zero hex prefix difficulty.
    pub fn verify_pow(&self, difficulty: usize) -> bool {
        let prefix = "0".repeat(difficulty);
        let mut hasher = Sha256::new();
        hasher.update(b"PIRATE_PNS_GENESIS_POW:");
        hasher.update(self.handle.as_bytes());
        hasher.update(self.owner_pubkey);
        hasher.update(self.nonce.to_le_bytes());
        let hex = format!("{:x}", hasher.finalize());
        hex.starts_with(&prefix)
    }

    /// Signs the claim in-place using the owner's Ed25519 signing key.
    pub fn sign(&mut self, signing_key: &SigningKey) {
        let digest = Self::signature_digest(
            &self.handle,
            &self.owner_pubkey,
            self.nonce,
            &self.hash,
            self.sequence,
            self.timestamp,
        );
        let sig = signing_key.sign(&digest);
        self.signature = sig.to_bytes();
    }

    /// Verifies the digital signature against owner_pubkey.
    pub fn verify_signature(&self) -> Result<(), PnsError> {
        let verifying_key =
            VerifyingKey::from_bytes(&self.owner_pubkey).map_err(|_| PnsError::InvalidPublicKey)?;
        let signature = Signature::from_bytes(&self.signature);
        let digest = Self::signature_digest(
            &self.handle,
            &self.owner_pubkey,
            self.nonce,
            &self.hash,
            self.sequence,
            self.timestamp,
        );
        verifying_key
            .verify(&digest, &signature)
            .map_err(|_| PnsError::InvalidSignature)
    }

    /// Mines a brand new Genesis HandleClaim with Proof-of-Work and signs it.
    pub fn mine_genesis(
        handle: String,
        signing_key: &SigningKey,
        content_hash: [u8; 32],
        difficulty: usize,
    ) -> Self {
        let owner_pubkey = signing_key.verifying_key().to_bytes();
        let prefix = "0".repeat(difficulty);
        let mut nonce = 0u64;
        loop {
            let mut hasher = Sha256::new();
            hasher.update(b"PIRATE_PNS_GENESIS_POW:");
            hasher.update(handle.as_bytes());
            hasher.update(owner_pubkey);
            hasher.update(nonce.to_le_bytes());
            let hex = format!("{:x}", hasher.finalize());

            if hex.starts_with(&prefix) {
                break;
            }
            nonce += 1;
        }

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut claim = Self {
            handle,
            owner_pubkey,
            nonce,
            hash: content_hash,
            sequence: 0,
            timestamp,
            signature: [0u8; 64],
        };

        claim.sign(signing_key);
        claim
    }

    /// Creates and signs an update for an existing claim (increments sequence, keeps PoW nonce).
    pub fn create_update(
        &self,
        signing_key: &SigningKey,
        new_content_hash: [u8; 32],
    ) -> Result<Self, PnsError> {
        let pubkey_bytes = signing_key.verifying_key().to_bytes();
        if pubkey_bytes != self.owner_pubkey {
            return Err(PnsError::UnauthorizedKey);
        }

        let timestamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        let mut updated = Self {
            handle: self.handle.clone(),
            owner_pubkey: self.owner_pubkey,
            nonce: self.nonce,
            hash: new_content_hash,
            sequence: self.sequence + 1,
            timestamp,
            signature: [0u8; 64],
        };

        updated.sign(signing_key);
        Ok(updated)
    }

    /// Validates this claim against an existing registered claim in the local vault.
    pub fn validate_against_existing(
        &self,
        existing: Option<&HandleClaim>,
        difficulty: usize,
    ) -> Result<(), PnsError> {
        // 1. Signature must always verify
        self.verify_signature()?;

        match existing {
            None => {
                // Genesis claim: must satisfy PoW difficulty
                if !self.verify_pow(difficulty) {
                    return Err(PnsError::InsufficientProofOfWork);
                }
                Ok(())
            }
            Some(prev) => {
                // Ownership check: public key must match original owner
                if self.owner_pubkey != prev.owner_pubkey {
                    return Err(PnsError::OwnershipHijackAttempt);
                }
                // PoW nonce must match original genesis
                if self.nonce != prev.nonce {
                    return Err(PnsError::InvalidNonce);
                }
                // Freshness check: sequence must be greater, or if equal, timestamp must be newer
                if self.sequence < prev.sequence
                    || (self.sequence == prev.sequence && self.timestamp <= prev.timestamp)
                {
                    return Err(PnsError::StaleUpdate);
                }
                Ok(())
            }
        }
    }
}

#[derive(Default)]
pub struct PnsRegistry {
    claims: HashMap<String, HandleClaim>,
}

impl PnsRegistry {
    pub fn new() -> Self {
        Self {
            claims: HashMap::new(),
        }
    }

    pub fn register_or_update(
        &mut self,
        claim: HandleClaim,
        difficulty: usize,
    ) -> Result<(), PnsError> {
        let existing = self.claims.get(&claim.handle);
        claim.validate_against_existing(existing, difficulty)?;
        self.claims.insert(claim.handle.clone(), claim);
        Ok(())
    }

    pub fn register_claim(&mut self, claim: HandleClaim) {
        self.claims.insert(claim.handle.clone(), claim);
    }

    pub fn resolve(&self, handle: &str) -> Option<&HandleClaim> {
        self.claims.get(handle)
    }

    pub fn all_claims(&self) -> Vec<HandleClaim> {
        self.claims.values().cloned().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{thread_rng, RngCore};

    fn test_signing_key() -> SigningKey {
        let mut secret = [0u8; 32];
        thread_rng().fill_bytes(&mut secret);
        SigningKey::from_bytes(&secret)
    }

    #[test]
    fn test_mine_genesis_and_signature_verification() {
        let key = test_signing_key();
        let claim = HandleClaim::mine_genesis("satoshi".to_string(), &key, [0xabu8; 32], 2);

        assert_eq!(claim.handle, "satoshi");
        assert_eq!(claim.sequence, 0);
        assert!(claim.verify_pow(2));
        assert!(claim.verify_signature().is_ok());
    }

    #[test]
    fn test_valid_update_without_remine() {
        let key = test_signing_key();
        let genesis = HandleClaim::mine_genesis("alice".to_string(), &key, [1u8; 32], 2);
        let update = genesis.create_update(&key, [2u8; 32]).unwrap();

        assert_eq!(update.sequence, 1);
        assert_eq!(update.nonce, genesis.nonce);
        assert_eq!(update.hash, [2u8; 32]);
        assert!(update.verify_signature().is_ok());

        assert!(update.validate_against_existing(Some(&genesis), 2).is_ok());
    }

    #[test]
    fn test_hijack_attempt_rejected() {
        let owner_key = test_signing_key();
        let attacker_key = test_signing_key();

        let genesis = HandleClaim::mine_genesis("bob".to_string(), &owner_key, [1u8; 32], 2);

        // Attacker creates a claim for "bob" signed with attacker's key
        let mut attack_claim =
            HandleClaim::mine_genesis("bob".to_string(), &attacker_key, [9u8; 32], 2);
        attack_claim.sequence = 10;
        attack_claim.sign(&attacker_key);

        let result = attack_claim.validate_against_existing(Some(&genesis), 2);
        assert_eq!(result, Err(PnsError::OwnershipHijackAttempt));
    }

    #[test]
    fn test_stale_update_rejected() {
        let key = test_signing_key();
        let genesis = HandleClaim::mine_genesis("carol".to_string(), &key, [1u8; 32], 2);
        let update = genesis.create_update(&key, [2u8; 32]).unwrap();

        // Attempting to apply genesis over update should fail as stale
        let result = genesis.validate_against_existing(Some(&update), 2);
        assert_eq!(result, Err(PnsError::StaleUpdate));
    }
}
