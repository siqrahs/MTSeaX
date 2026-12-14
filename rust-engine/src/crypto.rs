//! Crypto utilities for API key encryption

use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroize;
use std::sync::Mutex;
use base64::{Engine as _, engine::general_purpose};

const KEY_LENGTH: usize = 32; // 256 bits
const NONCE_LENGTH: usize = 12; // 96 bits for GCM
const TAG_LENGTH: usize = 16; // 128 bits

lazy_static::lazy_static! {
    static ref MASTER_KEY: Mutex<Option<[u8; KEY_LENGTH]>> = Mutex::new(None);
}

pub struct ApiKeyManager;

impl ApiKeyManager {
    pub fn new() -> Self {
        Self
    }

    /// Generate or retrieve master key
    fn get_or_create_master_key() -> Result<[u8; KEY_LENGTH], CryptoError> {
        let mut guard = MASTER_KEY.lock().unwrap();
        if let Some(key) = *guard {
            return Ok(key);
        }

        // In a real Android app, this would come from Android Keystore
        // For now, we generate a random key (not persistent across restarts)
        // TODO: Integrate with Android Keystore via JNI
        let mut key = [0u8; KEY_LENGTH];
        let rng = SystemRandom::new();
        rng.fill(&mut key).map_err(|_| CryptoError::RandomGeneration)?;

        *guard = Some(key);
        Ok(key)
    }

    /// Encrypt API key
    pub fn encrypt_key(&self, api_key: &str) -> Result<String, CryptoError> {
        let master_key = Self::get_or_create_master_key()?;
        let unbound_key = UnboundKey::new(&AES_256_GCM, &master_key)
            .map_err(|_| CryptoError::KeyCreation)?;
        let key = LessSafeKey::new(unbound_key);

        let mut nonce_bytes = [0u8; NONCE_LENGTH];
        let rng = SystemRandom::new();
        rng.fill(&mut nonce_bytes).map_err(|_| CryptoError::RandomGeneration)?;

        let mut in_out = api_key.as_bytes().to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = Aad::empty();

        key.seal_in_place_append_tag(nonce, aad, &mut in_out)
            .map_err(|_| CryptoError::Encryption)?;

        // Prepend nonce to ciphertext
        let mut result = nonce_bytes.to_vec();
        result.extend_from_slice(&in_out);

        // Base64 encode
        Ok(general_purpose::STANDARD.encode(&result))
    }

    /// Decrypt API key
    pub fn decrypt_key(&self, encrypted: &str) -> Result<String, CryptoError> {
        let master_key = Self::get_or_create_master_key()?;
        let unbound_key = UnboundKey::new(&AES_256_GCM, &master_key)
            .map_err(|_| CryptoError::KeyCreation)?;
        let key = LessSafeKey::new(unbound_key);

        let data = general_purpose::STANDARD.decode(encrypted).map_err(|_| CryptoError::InvalidBase64)?;
        if data.len() < NONCE_LENGTH + TAG_LENGTH {
            return Err(CryptoError::InvalidCiphertext);
        }

        let (nonce_bytes, ciphertext) = data.split_at(NONCE_LENGTH);
        let mut nonce_bytes = [0u8; NONCE_LENGTH];
        nonce_bytes.copy_from_slice(nonce_bytes);

        let mut in_out = ciphertext.to_vec();
        let nonce = Nonce::assume_unique_for_key(nonce_bytes);
        let aad = Aad::empty();

        let plaintext = key.open_in_place(nonce, aad, &mut in_out)
            .map_err(|_| CryptoError::Decryption)?;

        String::from_utf8(plaintext.to_vec()).map_err(|_| CryptoError::InvalidUtf8)
    }

    /// Store API key (encrypted)
    pub fn store_key(&self, api_key: &str) -> Result<(), CryptoError> {
        let encrypted = self.encrypt_key(api_key)?;
        // In Android, this would be stored in SharedPreferences or DataStore
        // For now, we just return the encrypted string
        // The Android side should persist this
        log::debug!("API key stored (encrypted): {}", &encrypted[..16.min(encrypted.len())]);
        Ok(())
    }

    /// Clear stored API key
    pub fn clear_key(&self) -> Result<(), CryptoError> {
        // Android side should clear the stored encrypted key
        log::debug!("API key cleared");
        Ok(())
    }

    /// Retrieve and decrypt stored API key
    pub fn retrieve_key(&self, encrypted: &str) -> Result<String, CryptoError> {
        self.decrypt_key(encrypted)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("Random generation failed")]
    RandomGeneration,
    #[error("Key creation failed")]
    KeyCreation,
    #[error("Encryption failed")]
    Encryption,
    #[error("Decryption failed")]
    Decryption,
    #[error("Invalid base64")]
    InvalidBase64,
    #[error("Invalid ciphertext")]
    InvalidCiphertext,
    #[error("Invalid UTF-8")]
    InvalidUtf8,
}

use base64;

// Zeroize implementation for sensitive data
impl Zeroize for ApiKeyManager {
    fn zeroize(&mut self) {
        // Clear master key
        if let Ok(mut guard) = MASTER_KEY.lock() {
            if let Some(ref mut key) = *guard {
                key.zeroize();
            }
            *guard = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt() {
        let manager = ApiKeyManager::new();
        let api_key = "test_api_key_1234567890abcdef";

        let encrypted = manager.encrypt_key(api_key).unwrap();
        assert!(!encrypted.is_empty());

        let decrypted = manager.decrypt_key(&encrypted).unwrap();
        assert_eq!(decrypted, api_key);
    }

    #[test]
    fn test_different_keys() {
        let manager = ApiKeyManager::new();
        let key1 = "key_one";
        let key2 = "key_two";

        let enc1 = manager.encrypt_key(key1).unwrap();
        let enc2 = manager.encrypt_key(key2).unwrap();

        assert_ne!(enc1, enc2);

        assert_eq!(manager.decrypt_key(&enc1).unwrap(), key1);
        assert_eq!(manager.decrypt_key(&enc2).unwrap(), key2);
    }
}
