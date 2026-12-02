use bip39::{Language, Mnemonic};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

#[derive(Clone, Serialize, Deserialize)]
pub struct SecureIdentity {
    pub signing_key: SigningKey,
    pub mnemonic_phrase: String,
}

impl SecureIdentity {
    pub fn generate() -> Result<Self, Box<dyn std::error::Error>> {
        Self::generate_with_passphrase("")
    }

    pub fn generate_with_passphrase(passphrase: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let mut rng = OsRng;
        let mut entropy = [0u8; 32];
        rng.fill_bytes(&mut entropy);

        let mnemonic = Mnemonic::from_entropy_in(Language::English, &entropy)?;
        let mnemonic_phrase = mnemonic.to_string();

        let seed = mnemonic.to_seed(passphrase);
        let mut hasher = Sha256::new();
        hasher.update(seed);
        let result = hasher.finalize();
        let mut secret_bytes = [0u8; 32];
        secret_bytes.copy_from_slice(&result);

        let signing_key = SigningKey::from_bytes(&secret_bytes);

        Ok(Self {
            signing_key,
            mnemonic_phrase,
        })
    }

    pub fn recover(phrase: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Self::recover_with_passphrase(phrase, "")
    }

    pub fn recover_with_passphrase(
        phrase: &str,
        passphrase: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase)?;
        let seed = mnemonic.to_seed(passphrase);
        let mut hasher = Sha256::new();
        hasher.update(seed);
        let result = hasher.finalize();
        let mut secret_bytes = [0u8; 32];
        secret_bytes.copy_from_slice(&result);

        let signing_key = SigningKey::from_bytes(&secret_bytes);

        Ok(Self {
            signing_key,
            mnemonic_phrase: phrase.to_string(),
        })
    }
}

fn pubkey_to_hex(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedDeviceBinding {
    pub root_pubkey: String,
    pub root_handle: String,
    pub device_name: String,
    pub expires_at: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SavedIdentityMetadata {
    pub handle: String,
    pub phrase: String,
    pub passphrase_protected: bool,
    pub expected_pubkey_hex: Option<String>,
    pub linked_binding: Option<LinkedDeviceBinding>,
}

pub enum IdentityLoadState {
    Loaded {
        identity: Box<SecureIdentity>,
        handle: String,
        passphrase_protected: bool,
        linked_binding: Option<LinkedDeviceBinding>,
    },
    LockedPassphrase {
        handle: String,
        phrase: String,
        expected_pubkey_hex: Option<String>,
        linked_binding: Option<LinkedDeviceBinding>,
    },
    NeedsOnboarding,
}

pub fn read_saved_identity_file(
    identity_path: &Path,
) -> Result<Option<SavedIdentityMetadata>, Box<dyn std::error::Error>> {
    if !identity_path.exists() {
        return Ok(None);
    }
    let saved_data = fs::read_to_string(identity_path)?;
    let lines: Vec<&str> = saved_data.lines().collect();

    let handle = lines.first().unwrap_or(&"anonymous").trim().to_string();
    let phrase = lines.get(1).unwrap_or(&"").trim().to_string();
    if phrase.is_empty() {
        return Err("Corrupted identity file: missing recovery phrase.".into());
    }

    let mut passphrase_protected = false;
    let mut expected_pubkey_hex = None;
    let mut linked_root_pubkey: Option<String> = None;
    let mut linked_root_handle: Option<String> = None;
    let mut device_name: Option<String> = None;
    let mut expires_at: Option<u64> = None;

    for line in lines.iter().skip(2) {
        let trimmed = line.trim();
        if trimmed == "passphrase_protected=true" {
            passphrase_protected = true;
        } else if let Some(pk) = trimmed.strip_prefix("pubkey=") {
            let clean = pk.trim().to_lowercase();
            if clean.len() == 64 {
                expected_pubkey_hex = Some(clean);
            }
        } else if let Some(rpk) = trimmed.strip_prefix("linked_root_pubkey=") {
            let clean = rpk.trim().to_lowercase();
            if clean.len() == 64 {
                linked_root_pubkey = Some(clean);
            }
        } else if let Some(rh) = trimmed.strip_prefix("linked_root_handle=") {
            let clean = rh.trim().to_string();
            if !clean.is_empty() {
                linked_root_handle = Some(clean);
            }
        } else if let Some(dn) = trimmed.strip_prefix("device_name=") {
            let clean = dn.trim().to_string();
            if !clean.is_empty() {
                device_name = Some(clean);
            }
        } else if let Some(exp) = trimmed.strip_prefix("expires_at=") {
            if let Ok(ts) = exp.trim().parse::<u64>() {
                expires_at = Some(ts);
            }
        }
    }

    let linked_binding = linked_root_pubkey.map(|root_pubkey| LinkedDeviceBinding {
        root_pubkey,
        root_handle: linked_root_handle.unwrap_or_else(|| handle.clone()),
        device_name: device_name.unwrap_or_else(|| "Linked Device".to_string()),
        expires_at,
    });

    Ok(Some(SavedIdentityMetadata {
        handle,
        phrase,
        passphrase_protected,
        expected_pubkey_hex,
        linked_binding,
    }))
}

pub fn try_load_identity_at(
    identity_path: &Path,
) -> Result<IdentityLoadState, Box<dyn std::error::Error>> {
    let Some(meta) = read_saved_identity_file(identity_path)? else {
        return Ok(IdentityLoadState::NeedsOnboarding);
    };

    if meta.passphrase_protected {
        return Ok(IdentityLoadState::LockedPassphrase {
            handle: meta.handle,
            phrase: meta.phrase,
            expected_pubkey_hex: meta.expected_pubkey_hex,
            linked_binding: meta.linked_binding,
        });
    }

    let identity = SecureIdentity::recover(&meta.phrase)?;
    Ok(IdentityLoadState::Loaded {
        identity: Box::new(identity),
        handle: meta.handle,
        passphrase_protected: false,
        linked_binding: meta.linked_binding,
    })
}

pub struct UnlockedIdentity {
    pub identity: SecureIdentity,
    pub handle: String,
    pub passphrase_protected: bool,
    pub linked_binding: Option<LinkedDeviceBinding>,
}

pub fn unlock_saved_identity_at(
    identity_path: &Path,
    passphrase: &str,
) -> Result<UnlockedIdentity, Box<dyn std::error::Error>> {
    let meta = read_saved_identity_file(identity_path)?
        .ok_or_else(|| "No saved identity file found on this node.".to_string())?;

    let effective_pass = if meta.passphrase_protected {
        passphrase
    } else {
        ""
    };
    let identity = SecureIdentity::recover_with_passphrase(&meta.phrase, effective_pass)?;
    if let Some(expected) = meta.expected_pubkey_hex {
        let actual = pubkey_to_hex(&identity.signing_key.verifying_key().to_bytes());
        if actual != expected {
            return Err("Incorrect security passphrase for saved identity.".into());
        }
    }
    Ok(UnlockedIdentity {
        identity,
        handle: meta.handle,
        passphrase_protected: meta.passphrase_protected,
        linked_binding: meta.linked_binding,
    })
}

pub fn save_identity_at(
    identity_path: &Path,
    handle: &str,
    identity: &SecureIdentity,
    passphrase_protected: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    save_identity_with_binding_at(identity_path, handle, identity, passphrase_protected, None)
}

pub fn save_identity_with_binding_at(
    identity_path: &Path,
    handle: &str,
    identity: &SecureIdentity,
    passphrase_protected: bool,
    linked_binding: Option<&LinkedDeviceBinding>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(parent) = identity_path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let pk_hex = pubkey_to_hex(&identity.signing_key.verifying_key().to_bytes());
    let mut lines = vec![handle.to_string(), identity.mnemonic_phrase.clone()];
    if passphrase_protected {
        lines.push("passphrase_protected=true".to_string());
    }
    lines.push(format!("pubkey={}", pk_hex));
    if let Some(b) = linked_binding {
        lines.push(format!("linked_root_pubkey={}", b.root_pubkey.to_lowercase()));
        lines.push(format!("linked_root_handle={}", b.root_handle));
        lines.push(format!("device_name={}", b.device_name));
        if let Some(exp) = b.expires_at {
            lines.push(format!("expires_at={}", exp));
        }
    }
    let file_content = format!("{}\n", lines.join("\n"));
    fs::write(identity_path, file_content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(identity_path, fs::Permissions::from_mode(0o600));
    }
    Ok(())
}

pub fn initialize_or_recover_identity(
) -> Result<(SecureIdentity, String), Box<dyn std::error::Error>> {
    initialize_or_recover_identity_at(Path::new("node_identity.key"))
}

pub fn initialize_or_recover_identity_at(
    identity_path: &Path,
) -> Result<(SecureIdentity, String), Box<dyn std::error::Error>> {
    if let Some(meta) = read_saved_identity_file(identity_path)? {
        println!(
            "[Identity] Found existing {}. Attempting secure load...",
            identity_path.display()
        );
        let passphrase = if meta.passphrase_protected {
            print!("Enter your identity security extension word (pepper): ");
            io::stdout().flush()?;
            let mut pass_input = String::new();
            io::stdin().read_line(&mut pass_input)?;
            pass_input.trim().to_string()
        } else {
            String::new()
        };

        let unlocked = unlock_saved_identity_at(identity_path, &passphrase)?;
        println!(
            "[Identity] Successfully loaded identity for handle: '{}'",
            unlocked.handle
        );
        return Ok((unlocked.identity, unlocked.handle));
    }

    println!("\n===========================================================");
    println!("        🏴‍☠️ PIRATE RADIO: SOVEREIGN IDENTITY WIZARD        ");
    println!("===========================================================");
    println!("1. Generate a brand new node identity");
    println!("2. Recover an existing identity from 24-word phrase");
    print!("Select an option (1 or 2): ");
    io::stdout().flush()?;

    let mut choice_input = String::new();
    io::stdin().read_line(&mut choice_input)?;
    let choice = choice_input.trim();

    let (identity, handle, passphrase_used, passphrase_info) = if choice == "2" {
        print!("Enter your 24-word recovery phrase: ");
        io::stdout().flush()?;
        let mut phrase_input = String::new();
        io::stdin().read_line(&mut phrase_input)?;
        let phrase = phrase_input.trim().to_string();

        print!("Enter your optional security extension word (leave blank if none used): ");
        io::stdout().flush()?;
        let mut pass_input = String::new();
        io::stdin().read_line(&mut pass_input)?;
        let passphrase = pass_input.trim().to_string();

        print!("Enter your node handle/alias: ");
        io::stdout().flush()?;
        let mut handle_input = String::new();
        io::stdin().read_line(&mut handle_input)?;
        let handle = handle_input.trim().to_string();
        let handle = if handle.is_empty() {
            "pirate_node".to_string()
        } else {
            handle
        };

        let identity = SecureIdentity::recover_with_passphrase(&phrase, &passphrase)?;
        (
            identity,
            handle,
            !passphrase.is_empty(),
            "Identity successfully recovered via 24-word phrase".to_string(),
        )
    } else {
        print!("Enter your sovereign node handle or alias: ");
        io::stdout().flush()?;
        let mut handle_input = String::new();
        io::stdin().read_line(&mut handle_input)?;
        let handle = handle_input.trim().to_string();
        let handle = if handle.is_empty() {
            "pirate_node".to_string()
        } else {
            handle
        };

        println!("\n[Security Option] Enter an optional single-word security extension (pepper)");
        print!("to derive a passphrase-protected BIP-39 key (leave blank for none): ");
        io::stdout().flush()?;

        let mut passphrase_input = String::new();
        io::stdin().read_line(&mut passphrase_input)?;
        let passphrase = passphrase_input.trim().to_string();

        let identity = SecureIdentity::generate_with_passphrase(&passphrase)?;
        (
            identity,
            handle,
            !passphrase.is_empty(),
            "Generated new high-entropy identity".to_string(),
        )
    };

    save_identity_at(identity_path, &handle, &identity, passphrase_used)?;

    println!("\n[SUCCESS] {}", passphrase_info);
    println!("------------------------------------------------------------------");
    println!("SOVEREIGN HANDLE: {}", handle);
    println!("YOUR 24-WORD RECOVERY PHRASE (STORE OFFLINE SECURELY):");
    println!("{}", identity.mnemonic_phrase);
    println!("------------------------------------------------------------------\n");

    Ok((identity, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_and_recover_deterministic_keys() {
        let identity = SecureIdentity::generate().expect("should generate identity");
        let recovered =
            SecureIdentity::recover(&identity.mnemonic_phrase).expect("should recover identity");

        assert_eq!(
            identity.signing_key.to_bytes(),
            recovered.signing_key.to_bytes()
        );
        assert_eq!(identity.mnemonic_phrase, recovered.mnemonic_phrase);
    }

    #[test]
    fn test_passphrase_derives_distinct_deterministic_keys() {
        let identity =
            SecureIdentity::generate_with_passphrase("blackbeard").expect("should generate");
        let recovered_same =
            SecureIdentity::recover_with_passphrase(&identity.mnemonic_phrase, "blackbeard")
                .expect("should recover with same passphrase");
        let recovered_none =
            SecureIdentity::recover(&identity.mnemonic_phrase).expect("should recover without");

        assert_eq!(
            identity.signing_key.to_bytes(),
            recovered_same.signing_key.to_bytes()
        );
        assert_ne!(
            identity.signing_key.to_bytes(),
            recovered_none.signing_key.to_bytes()
        );
    }

    #[test]
    fn test_non_interactive_load_save_and_passphrase_unlock() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "pirate_id_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let key_path = tmp_dir.join("node_identity.key");

        // Missing file -> NeedsOnboarding
        assert!(matches!(
            try_load_identity_at(&key_path).unwrap(),
            IdentityLoadState::NeedsOnboarding
        ));

        // Unprotected save -> Loaded immediately
        let id1 = SecureIdentity::generate().unwrap();
        save_identity_at(&key_path, "captain_test", &id1, false).unwrap();
        match try_load_identity_at(&key_path).unwrap() {
            IdentityLoadState::Loaded {
                identity,
                handle,
                passphrase_protected,
                linked_binding,
            } => {
                assert_eq!(handle, "captain_test");
                assert!(!passphrase_protected);
                assert!(linked_binding.is_none());
                assert_eq!(identity.signing_key.to_bytes(), id1.signing_key.to_bytes());
            }
            _ => panic!("expected Loaded state for unprotected key"),
        }

        // Passphrase-protected save -> LockedPassphrase, verifies right vs wrong passphrase
        let id2 = SecureIdentity::generate_with_passphrase("kraken99").unwrap();
        save_identity_at(&key_path, "locked_cap", &id2, true).unwrap();
        assert!(matches!(
            try_load_identity_at(&key_path).unwrap(),
            IdentityLoadState::LockedPassphrase { ref handle, .. } if handle == "locked_cap"
        ));
        assert!(unlock_saved_identity_at(&key_path, "wrongpass").is_err());
        let unlocked = unlock_saved_identity_at(&key_path, "kraken99").unwrap();
        assert_eq!(unlocked.handle, "locked_cap");
        assert!(unlocked.passphrase_protected);
        assert!(unlocked.linked_binding.is_none());
        assert_eq!(unlocked.identity.signing_key.to_bytes(), id2.signing_key.to_bytes());

        // Linked device binding round-trip (device key never stores root mnemonic)
        let dev_id = SecureIdentity::generate().unwrap();
        let bind = LinkedDeviceBinding {
            root_pubkey: "a".repeat(64),
            root_handle: "blackbeard".to_string(),
            device_name: "Pixel 9".to_string(),
            expires_at: Some(1_900_000_000),
        };
        save_identity_with_binding_at(&key_path, "blackbeard", &dev_id, false, Some(&bind))
            .unwrap();
        match try_load_identity_at(&key_path).unwrap() {
            IdentityLoadState::Loaded {
                linked_binding, ..
            } => {
                assert_eq!(linked_binding, Some(bind));
            }
            _ => panic!("expected Loaded state for linked device"),
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
