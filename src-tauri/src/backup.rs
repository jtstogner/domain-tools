use std::num::NonZeroU32;
use std::path::PathBuf;

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};

const PBKDF2_ITERATIONS: u32 = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedBackupEnvelope {
    pub format: String,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

fn derive_key(password: &str, salt: &[u8]) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERATIONS).expect("non-zero iterations"),
        salt,
        password.as_bytes(),
        &mut key,
    );
    key
}

pub fn encrypt_backup_payload(plaintext_json: &str, password: &str) -> Result<String, String> {
    if password.trim().len() < 4 {
        return Err("Backup passphrase must be at least 4 characters".to_string());
    }
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rng.fill(&mut salt)
        .map_err(|_| "Failed generating random salt".to_string())?;
    rng.fill(&mut nonce_bytes)
        .map_err(|_| "Failed generating random nonce".to_string())?;

    let key_bytes = derive_key(password, &salt);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "Failed initializing AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let mut in_out = plaintext_json.as_bytes().to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(b"domain-tools-backup-v1"),
        &mut in_out,
    )
    .map_err(|_| "Failed encrypting backup payload".to_string())?;

    let envelope = EncryptedBackupEnvelope {
        format: "domain-tools-backup-v1".to_string(),
        salt_b64: STANDARD.encode(salt),
        nonce_b64: STANDARD.encode(nonce_bytes),
        ciphertext_b64: STANDARD.encode(in_out),
    };
    serde_json::to_string_pretty(&envelope)
        .map_err(|e| format!("Failed serializing backup envelope: {e}"))
}

pub fn decrypt_backup_payload(envelope_json: &str, password: &str) -> Result<String, String> {
    if password.trim().is_empty() {
        return Err("Passphrase is required to decrypt backup".to_string());
    }
    let envelope: EncryptedBackupEnvelope = serde_json::from_str(envelope_json)
        .map_err(|e| format!("Invalid encrypted backup file: {e}"))?;
    if envelope.format != "domain-tools-backup-v1" {
        return Err(format!("Unsupported backup format: {}", envelope.format));
    }

    let salt = STANDARD
        .decode(envelope.salt_b64.trim())
        .map_err(|e| format!("Invalid backup salt: {e}"))?;
    let nonce_vec = STANDARD
        .decode(envelope.nonce_b64.trim())
        .map_err(|e| format!("Invalid backup nonce: {e}"))?;
    let nonce_bytes: [u8; 12] = nonce_vec
        .try_into()
        .map_err(|_| "Invalid backup nonce length".to_string())?;
    let mut ciphertext = STANDARD
        .decode(envelope.ciphertext_b64.trim())
        .map_err(|e| format!("Invalid backup ciphertext: {e}"))?;

    let key_bytes = derive_key(password, &salt);
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "Failed initializing AES-256-GCM key".to_string())?;
    let key = LessSafeKey::new(unbound);

    let plaintext = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(b"domain-tools-backup-v1"),
            &mut ciphertext,
        )
        .map_err(|_| "Decryption failed — incorrect passphrase or corrupted backup file".to_string())?;

    String::from_utf8(plaintext.to_vec())
        .map_err(|e| format!("Decrypted backup is not valid UTF-8: {e}"))
}

pub fn validate_archive_filename(raw: &str) -> Result<String, String> {
    let clean = raw.trim();
    if clean.is_empty()
        || clean.contains('/')
        || clean.contains('\\')
        || clean.contains("..")
        || clean.chars().any(|c| c.is_control())
    {
        return Err("Invalid archive filename".to_string());
    }
    let lower = clean.to_lowercase();
    if !(lower.ends_with(".html") || lower.ends_with(".md") || lower.ends_with(".json")) {
        return Err("Archive filename must end in .html, .md, or .json".to_string());
    }
    Ok(clean.to_string())
}

pub fn write_archive_report(
    dir_path: &str,
    filename: &str,
    content: &str,
) -> Result<String, String> {
    let dir = dir_path.trim();
    if dir.is_empty() {
        return Err("Archive directory path cannot be empty".to_string());
    }
    let safe_name = validate_archive_filename(filename)?;
    let folder = PathBuf::from(dir);
    std::fs::create_dir_all(&folder)
        .map_err(|e| format!("Failed creating archive folder '{dir}': {e}"))?;
    let dest = folder.join(safe_name);
    std::fs::write(&dest, content.as_bytes())
        .map_err(|e| format!("Failed writing archive file: {e}"))?;
    Ok(dest.to_string_lossy().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypted_backup_roundtrip_and_wrong_password() {
        let sample = r#"{"watchlist":["example.com"],"sqlite":{"domains":1}}"#;
        let encrypted = encrypt_backup_payload(sample, "s3cr3t-pass").expect("encrypt ok");
        assert!(!encrypted.contains("example.com"));
        let decrypted = decrypt_backup_payload(&encrypted, "s3cr3t-pass").expect("decrypt ok");
        assert_eq!(decrypted, sample);
        assert!(decrypt_backup_payload(&encrypted, "wrong-pass").is_err());
    }

    #[test]
    fn test_validate_archive_filename() {
        assert_eq!(
            validate_archive_filename("example.com-2026-11-30.html").unwrap(),
            "example.com-2026-11-30.html"
        );
        assert!(validate_archive_filename("../escape.html").is_err());
        assert!(validate_archive_filename("sub/dir.html").is_err());
        assert!(validate_archive_filename("bad.exe").is_err());
    }
}
