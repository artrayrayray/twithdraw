use crate::error::CoreError;
use crate::note::ParsedNote;
use alloy_primitives::B256;
use crypto_box::aead::Aead;
use crypto_box::{Nonce, PublicKey, SalsaBox, SecretKey};
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const BACKUP_NONCE_LEN: usize = 24;
pub const BACKUP_EPHEM_PUBKEY_LEN: usize = 32;
pub const BACKUP_TAG_LEN: usize = 16;
pub const BACKUP_HEADER_LEN: usize = BACKUP_NONCE_LEN + BACKUP_EPHEM_PUBKEY_LEN;
pub const MIN_PACKED_BACKUP_LEN: usize = BACKUP_HEADER_LEN + BACKUP_TAG_LEN;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedBackupStore {
    pub chain_id: u64,
    pub synced_block: u64,
    pub blobs: Vec<Vec<u8>>,
}

impl EncryptedBackupStore {
    pub fn empty(chain_id: u64, synced_block: u64) -> Self {
        Self {
            chain_id,
            synced_block,
            blobs: Vec::new(),
        }
    }

    pub fn to_compressed_bytes(&self) -> Result<Vec<u8>, CoreError> {
        let json = serde_json::to_vec(self).map_err(|_| CoreError::SnapshotCorrupted)?;
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder
            .write_all(&json)
            .map_err(|_| CoreError::SnapshotCorrupted)?;
        encoder.finish().map_err(|_| CoreError::SnapshotCorrupted)
    }

    pub fn from_compressed_bytes(compressed: &[u8]) -> Result<Self, CoreError> {
        let mut decoder = GzDecoder::new(compressed);
        let mut json = Vec::new();
        decoder
            .read_to_end(&mut json)
            .map_err(|_| CoreError::SnapshotCorrupted)?;
        serde_json::from_slice(&json).map_err(|_| CoreError::SnapshotCorrupted)
    }
}

pub fn parse_recovery_secret_key(raw: &str) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let trimmed = raw.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if stripped.len() != 64 {
        return Err(CoreError::InvalidSecretInput);
    }
    let mut secret = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(stripped, &mut *secret).map_err(|_| CoreError::InvalidSecretInput)?;
    Ok(secret)
}

pub fn encryption_public_key_from_secret(secret_32: &[u8; 32]) -> [u8; 32] {
    SecretKey::from_bytes(*secret_32).public_key().to_bytes()
}

pub fn encrypt_note_for_backup<R: RngCore + ?Sized>(
    recipient_pub: &[u8; 32],
    plaintext_note: &str,
    rng: &mut R,
) -> Result<Vec<u8>, CoreError> {
    let mut ephem_secret = Zeroizing::new([0u8; 32]);
    rng.fill_bytes(&mut *ephem_secret);
    let ephem_sk = SecretKey::from_bytes(*ephem_secret);
    let ephem_pk = ephem_sk.public_key();

    let mut nonce_bytes = [0u8; BACKUP_NONCE_LEN];
    rng.fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    let recipient_pk = PublicKey::from_bytes(*recipient_pub);
    let salsa_box = SalsaBox::new(&recipient_pk, &ephem_sk);
    let ciphertext = salsa_box
        .encrypt(nonce, plaintext_note.as_bytes())
        .map_err(|_| CoreError::InvalidSecretInput)?;

    let mut packed = Vec::with_capacity(BACKUP_HEADER_LEN + ciphertext.len());
    packed.extend_from_slice(&nonce_bytes);
    packed.extend_from_slice(ephem_pk.as_bytes());
    packed.extend_from_slice(&ciphertext);
    Ok(packed)
}

fn trial_decrypt_with_secret_key(
    chain_id: u64,
    recipient_sk: &SecretKey,
    blob: &[u8],
) -> Option<ParsedNote> {
    if blob.len() < MIN_PACKED_BACKUP_LEN {
        return None;
    }
    let nonce = Nonce::from_slice(&blob[0..BACKUP_NONCE_LEN]);
    let ephem_bytes: [u8; BACKUP_EPHEM_PUBKEY_LEN] =
        blob[BACKUP_NONCE_LEN..BACKUP_HEADER_LEN].try_into().ok()?;
    let ephem_pk = PublicKey::from_bytes(ephem_bytes);
    let ciphertext = &blob[BACKUP_HEADER_LEN..];

    let salsa_box = SalsaBox::new(&ephem_pk, recipient_sk);
    let decrypted_bytes = Zeroizing::new(salsa_box.decrypt(nonce, ciphertext).ok()?);
    let utf8_str = std::str::from_utf8(&decrypted_bytes).ok()?;
    let plaintext = Zeroizing::new(utf8_str.to_string());
    ParsedNote::parse_echoer_decrypted(chain_id, plaintext.as_str()).ok()
}

pub fn trial_decrypt_backup_blob(
    chain_id: u64,
    secret_32: &[u8; 32],
    blob: &[u8],
) -> Option<ParsedNote> {
    let recipient_sk = SecretKey::from_bytes(*secret_32);
    trial_decrypt_with_secret_key(chain_id, &recipient_sk, blob)
}

pub fn trial_decrypt_all_blobs(
    chain_id: u64,
    secret_32: &[u8; 32],
    blobs: &[Vec<u8>],
) -> Vec<ParsedNote> {
    let recipient_sk = SecretKey::from_bytes(*secret_32);
    let mut seen_commitments: HashSet<B256> = HashSet::new();
    let mut recovered = Vec::new();
    for blob in blobs {
        if let Some(note) = trial_decrypt_with_secret_key(chain_id, &recipient_sk, blob) {
            if seen_commitments.insert(note.commitment) {
                recovered.push(note);
            }
        }
    }
    recovered
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::note::NoteSecrets;
    use rand::rngs::OsRng;

    #[test]
    fn parses_recovery_secret_key_and_rejects_malformed_hex() {
        let valid_prefixed =
            "  0x0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\n";
        let valid_upper = "0X0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";
        let valid_bare = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let k1 = parse_recovery_secret_key(valid_prefixed).unwrap();
        let k2 = parse_recovery_secret_key(valid_upper).unwrap();
        let k3 = parse_recovery_secret_key(valid_bare).unwrap();
        assert_eq!(*k1, *k2);
        assert_eq!(*k1, *k3);

        assert!(matches!(
            parse_recovery_secret_key("0x1234"),
            Err(CoreError::InvalidSecretInput)
        ));
        assert!(matches!(
            parse_recovery_secret_key(
                "0xzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"
            ),
            Err(CoreError::InvalidSecretInput)
        ));
    }

    #[test]
    fn roundtrips_classic_echoer_and_router_encrypted_notes_with_decoys() {
        let mut rng = OsRng;
        let alice_secret = parse_recovery_secret_key(
            "0x1111111111111111111111111111111111111111111111111111111111111111",
        )
        .unwrap();
        let alice_pub = encryption_public_key_from_secret(&alice_secret);

        let bob_secret = parse_recovery_secret_key(
            "0x2222222222222222222222222222222222222222222222222222222222222222",
        )
        .unwrap();
        let bob_pub = encryption_public_key_from_secret(&bob_secret);
        assert_ne!(alice_pub, bob_pub);

        let note_echoer_str = "tornado-eth-0.1-1-0x0101010101010101010101010101010101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202";
        let expected_note_1 = ParsedNote::parse(note_echoer_str).unwrap();

        let note_2_secrets = NoteSecrets::from_halves([0x33u8; 31], [0x44u8; 31]);
        let expected_note_2 = ParsedNote::from_parts(1, "eth", "0.1", note_2_secrets).unwrap();
        let note_router_str = format!(
            "0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc-0x{}",
            hex::encode(*expected_note_2.secrets.preimage_zeroizing())
        );

        let duplicate_note_1_router_str = format!(
            "0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc-0x{}",
            hex::encode(*expected_note_1.secrets.preimage_zeroizing())
        );

        let bob_note = ParsedNote::from_parts(
            1,
            "eth",
            "1",
            NoteSecrets::from_halves([0x55u8; 31], [0x66u8; 31]),
        )
        .unwrap();

        let blob_note_1 = encrypt_note_for_backup(&alice_pub, note_echoer_str, &mut rng).unwrap();
        let blob_note_2 = encrypt_note_for_backup(&alice_pub, &note_router_str, &mut rng).unwrap();
        let blob_note_1_dup =
            encrypt_note_for_backup(&alice_pub, &duplicate_note_1_router_str, &mut rng).unwrap();
        assert!(blob_note_1.len() >= MIN_PACKED_BACKUP_LEN);
        assert!(blob_note_2.len() >= MIN_PACKED_BACKUP_LEN);

        let decoy_short = vec![0xAAu8; MIN_PACKED_BACKUP_LEN - 1];
        let decoy_random = vec![0x77u8; 108];
        let decoy_bob = encrypt_note_for_backup(
            &bob_pub,
            bob_note.encode_secret_note_string().as_str(),
            &mut rng,
        )
        .unwrap();
        let decoy_non_note =
            encrypt_note_for_backup(&alice_pub, "not-a-valid-tornado-note", &mut rng).unwrap();
        let mut decoy_tampered = blob_note_1.clone();
        decoy_tampered[BACKUP_HEADER_LEN + 2] ^= 0x01;

        assert!(trial_decrypt_backup_blob(1, &alice_secret, &decoy_short).is_none());
        assert!(trial_decrypt_backup_blob(1, &alice_secret, &decoy_random).is_none());
        assert!(trial_decrypt_backup_blob(1, &alice_secret, &decoy_bob).is_none());
        assert!(trial_decrypt_backup_blob(1, &alice_secret, &decoy_non_note).is_none());
        assert!(trial_decrypt_backup_blob(1, &alice_secret, &decoy_tampered).is_none());

        let bob_recovered = trial_decrypt_backup_blob(1, &bob_secret, &decoy_bob).unwrap();
        assert_eq!(bob_recovered.commitment, bob_note.commitment);

        let all_blobs = vec![
            decoy_short,
            decoy_random,
            decoy_bob,
            blob_note_1,
            decoy_non_note,
            blob_note_2,
            decoy_tampered,
            blob_note_1_dup,
        ];
        let recovered = trial_decrypt_all_blobs(1, &alice_secret, &all_blobs);
        assert_eq!(recovered.len(), 2);
        assert_eq!(recovered[0].commitment, expected_note_1.commitment);
        assert_eq!(recovered[0].nullifier_hash, expected_note_1.nullifier_hash);
        assert_eq!(recovered[1].commitment, expected_note_2.commitment);
        assert_eq!(recovered[1].nullifier_hash, expected_note_2.nullifier_hash);

        let store = EncryptedBackupStore {
            chain_id: 1,
            synced_block: 19_500_000,
            blobs: all_blobs,
        };
        let compressed = store.to_compressed_bytes().unwrap();
        let restored = EncryptedBackupStore::from_compressed_bytes(&compressed).unwrap();
        assert_eq!(restored, store);
        assert!(matches!(
            EncryptedBackupStore::from_compressed_bytes(b"corrupted-gzip"),
            Err(CoreError::SnapshotCorrupted)
        ));
    }
}
