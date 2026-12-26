//! Node identity: an ed25519 keypair the node uses to authenticate to the hub.
//!
//! Enrollment proves possession of the key by signing
//! `b"warren-node-auth" || pubkey || timestamp.to_le_bytes()`. The hub then
//! either recognizes the pubkey as approved, or auto-approves it on a valid
//! enrollment token. The signed timestamp bounds replay of a captured Hello.

use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

const AUTH_DOMAIN: &[u8] = b"warren-node-auth";

pub struct Identity {
    signing: SigningKey,
}

impl Identity {
    /// Load the keypair from `path`, generating and saving a new one if absent.
    pub fn load_or_create(path: &str) -> Result<Identity> {
        if std::path::Path::new(path).exists() {
            let bytes = std::fs::read(path).with_context(|| format!("read key {path}"))?;
            let arr: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .context("bad key file (expected 32 bytes)")?;
            Ok(Identity {
                signing: SigningKey::from_bytes(&arr),
            })
        } else {
            let identity = Identity::generate();
            if let Some(dir) = std::path::Path::new(path).parent() {
                std::fs::create_dir_all(dir).ok();
            }
            // Owner-only from the moment the file exists: a post-write chmod
            // would leave a world-readable window.
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            {
                use std::io::Write;
                opts.open(path)
                    .and_then(|mut f| f.write_all(&identity.signing.to_bytes()))
                    .with_context(|| format!("write key {path}"))?;
            }
            Ok(identity)
        }
    }

    pub fn generate() -> Identity {
        // A signing key is just 32 random bytes; seeding it from the OS RNG
        // directly keeps us independent of ed25519-dalek's rand_core version.
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        Identity {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    pub fn pubkey(&self) -> Vec<u8> {
        self.signing.verifying_key().to_bytes().to_vec()
    }

    /// ed25519 signature over the auth message for `timestamp`.
    pub fn sign_auth(&self, timestamp: u64) -> Vec<u8> {
        let msg = auth_message(&self.pubkey(), timestamp);
        self.signing.sign(&msg).to_bytes().to_vec()
    }
}

fn auth_message(pubkey: &[u8], timestamp: u64) -> Vec<u8> {
    let mut m = Vec::with_capacity(AUTH_DOMAIN.len() + pubkey.len() + 8);
    m.extend_from_slice(AUTH_DOMAIN);
    m.extend_from_slice(pubkey);
    m.extend_from_slice(&timestamp.to_le_bytes());
    m
}

/// Hub side: verify a node's enrollment signature for the given timestamp.
pub fn verify_auth(pubkey: &[u8], timestamp: u64, signature: &[u8]) -> bool {
    let pk: [u8; 32] = match pubkey.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    let vk = match VerifyingKey::from_bytes(&pk) {
        Ok(v) => v,
        Err(_) => return false,
    };
    let sig: [u8; 64] = match signature.try_into() {
        Ok(a) => a,
        Err(_) => return false,
    };
    vk.verify_strict(
        &auth_message(pubkey, timestamp),
        &Signature::from_bytes(&sig),
    )
    .is_ok()
}

/// Full hex of a pubkey (the stable node key id).
pub fn fingerprint(pubkey: &[u8]) -> String {
    hex::encode(pubkey)
}

/// The code that approves a waiting device, e.g. `7K3Q-M2XB`.
///
/// It covers the device's key AND the hub certificate, and each side computes it
/// from what it saw itself. A device joining by address alone trusts the first
/// certificate it is shown; if that was someone in the middle, the code it
/// prints matches nothing on the real hub and cannot be approved.
pub fn approve_code(pubkey: &[u8], hub_fingerprint: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    // Crockford base32: no I, L, O or U to misread.
    const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut hash = Sha256::new();
    hash.update(b"warren-approve-v1");
    hash.update(pubkey);
    hash.update(
        hub_fingerprint
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
            .as_bytes(),
    );
    let digest = hash.finalize();
    let bits = digest[..5].iter().fold(0u64, |n, b| (n << 8) | *b as u64);
    let mut code = String::with_capacity(9);
    for i in (0..8).rev() {
        code.push(ALPHABET[(bits >> (i * 5)) as usize & 31] as char);
        if i == 4 {
            code.push('-');
        }
    }
    code
}

/// Compare a typed approval code with a real one, ignoring case and separators.
pub fn same_code(typed: &str, code: &str) -> bool {
    let canon = |s: &str| {
        s.chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>()
    };
    let typed = canon(typed);
    !typed.is_empty() && typed == canon(code)
}

/// Short human-friendly code (first 8 hex chars of the fingerprint).
pub fn short_code(pubkey: &[u8]) -> String {
    let n = pubkey.len().min(4);
    hex::encode(&pubkey[..n])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approve_code_depends_on_key_and_certificate() {
        let code = approve_code(&[1; 32], Some("AB"));
        assert_eq!(code.len(), 9);
        assert_eq!(code.as_bytes()[4], b'-');
        assert_eq!(code, approve_code(&[1; 32], Some("ab")));
        assert_ne!(code, approve_code(&[2; 32], Some("ab")));
        assert_ne!(code, approve_code(&[1; 32], Some("cd")));
        assert_ne!(code, approve_code(&[1; 32], None));
        assert!(same_code(&code.to_lowercase().replace('-', " "), &code));
        assert!(!same_code("", &code));
        assert!(!same_code("-", ""));
    }

    #[test]
    fn sign_then_verify_roundtrips() {
        let dir = std::env::temp_dir().join(format!("warren-key-{}", std::process::id()));
        let path = dir.to_string_lossy().to_string();
        let _ = std::fs::remove_file(&path);
        let id = Identity::load_or_create(&path).unwrap();
        let ts = 1_700_000_000;
        let sig = id.sign_auth(ts);
        assert!(verify_auth(&id.pubkey(), ts, &sig));
        // Wrong timestamp fails.
        assert!(!verify_auth(&id.pubkey(), ts + 1, &sig));
        // Persisted: reloading yields the same pubkey.
        let id2 = Identity::load_or_create(&path).unwrap();
        assert_eq!(id.pubkey(), id2.pubkey());
        let _ = std::fs::remove_file(&path);
    }
}
