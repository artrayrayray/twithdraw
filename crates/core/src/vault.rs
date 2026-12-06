use crate::error::CoreError;
use crate::note::{NoteSecrets, ParsedNote};
use alloy_primitives::{Address, B256};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub const VAULT_MAGIC: [u8; 8] = *b"TWVAULT1";
pub const VAULT_VERSION: u8 = 1;
pub const VAULT_HEADER_LEN: usize = 61;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultKdfParams {
    pub m_cost_kib: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Default for VaultKdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 65_536,
            t_cost: 3,
            p_cost: 4,
        }
    }
}

impl VaultKdfParams {
    pub fn fast_for_tests() -> Self {
        Self {
            m_cost_kib: 4_096,
            t_cost: 1,
            p_cost: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VaultHeader {
    pub version: u8,
    pub kdf: VaultKdfParams,
    pub salt: [u8; 16],
    pub nonce: [u8; 24],
}

impl VaultHeader {
    pub fn encode(&self) -> [u8; VAULT_HEADER_LEN] {
        let mut buf = [0u8; VAULT_HEADER_LEN];
        buf[0..8].copy_from_slice(&VAULT_MAGIC);
        buf[8] = self.version;
        buf[9..13].copy_from_slice(&self.kdf.m_cost_kib.to_le_bytes());
        buf[13..17].copy_from_slice(&self.kdf.t_cost.to_le_bytes());
        buf[17..21].copy_from_slice(&self.kdf.p_cost.to_le_bytes());
        buf[21..37].copy_from_slice(&self.salt);
        buf[37..61].copy_from_slice(&self.nonce);
        buf
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CoreError> {
        if bytes.len() < VAULT_HEADER_LEN {
            return Err(CoreError::VaultCorrupted);
        }
        if bytes[0..8] != VAULT_MAGIC || bytes[8] != VAULT_VERSION {
            return Err(CoreError::VaultCorrupted);
        }
        let m_cost_kib = u32::from_le_bytes(bytes[9..13].try_into().unwrap());
        let t_cost = u32::from_le_bytes(bytes[13..17].try_into().unwrap());
        let p_cost = u32::from_le_bytes(bytes[17..21].try_into().unwrap());
        if m_cost_kib < 1_024 || t_cost == 0 || p_cost == 0 {
            return Err(CoreError::VaultCorrupted);
        }
        let mut salt = [0u8; 16];
        salt.copy_from_slice(&bytes[21..37]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&bytes[37..61]);
        Ok(Self {
            version: VAULT_VERSION,
            kdf: VaultKdfParams {
                m_cost_kib,
                t_cost,
                p_cost,
            },
            salt,
            nonce,
        })
    }
}

pub fn derive_vault_key(
    password: &str,
    kdf: VaultKdfParams,
    salt: &[u8; 16],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let params = Params::new(kdf.m_cost_kib, kdf.t_cost, kdf.p_cost, Some(32))
        .map_err(|_| CoreError::VaultCorrupted)?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = Zeroizing::new([0u8; 32]);
    argon2
        .hash_password_into(password.as_bytes(), salt, &mut *key)
        .map_err(|_| CoreError::VaultCorrupted)?;
    Ok(key)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NoteSpentState {
    Unknown,
    Unspent,
    Confirming {
        tx_hash: Option<B256>,
        withdrawal_block: u64,
    },
    Spent {
        tx_hash: Option<B256>,
        withdrawal_block: u64,
    },
}

#[derive(Clone, Serialize, Deserialize)]
pub struct StoredNote {
    pub id: String,
    pub chain_id: u64,
    pub currency: String,
    pub amount: String,
    pub nullifier_hex: Zeroizing<String>,
    pub secret_hex: Zeroizing<String>,
    pub commitment: B256,
    pub nullifier_hash: B256,
    pub imported_at_unix: u64,
    pub leaf_index: Option<u32>,
    pub subsequent_deposits: Option<u32>,
    pub spent_state: NoteSpentState,
}

impl StoredNote {
    pub fn to_parsed_note(&self) -> Result<ParsedNote, CoreError> {
        let mut nul = Zeroizing::new([0u8; 31]);
        let mut sec = Zeroizing::new([0u8; 31]);
        hex::decode_to_slice(self.nullifier_hex.as_str(), &mut *nul)
            .map_err(|_| CoreError::VaultCorrupted)?;
        hex::decode_to_slice(self.secret_hex.as_str(), &mut *sec)
            .map_err(|_| CoreError::VaultCorrupted)?;
        let secrets = NoteSecrets::from_halves(*nul, *sec);
        ParsedNote::from_parts(self.chain_id, &self.currency, &self.amount, secrets)
    }

    pub fn encode_secret_note_string(&self) -> Result<Zeroizing<String>, CoreError> {
        Ok(self.to_parsed_note()?.encode_secret_note_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum QueueItemState {
    Planned,
    Submitted {
        tx_hash: Option<B256>,
        relayer_job_id: Option<String>,
        relayer_url: Option<String>,
    },
    Confirming {
        tx_hash: Option<B256>,
        withdrawal_block: u64,
    },
    Completed {
        tx_hash: Option<B256>,
        withdrawal_block: u64,
    },
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QueuedWithdrawal {
    pub note_id: String,
    pub recipient: Address,
    pub via_relayer: bool,
    pub max_fee_bps: u32,
    pub not_before_unix: u64,
    pub economy_gas_key_hex: Option<Zeroizing<String>>,
    pub state: QueueItemState,
}

#[derive(Default, Clone, Serialize, Deserialize)]
pub struct VaultData {
    pub next_seq: u32,
    pub notes: Vec<StoredNote>,
    pub queue: Vec<QueuedWithdrawal>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportOutcome {
    pub imported_ids: Vec<String>,
    pub duplicate_ids: Vec<String>,
}

impl VaultData {
    pub fn new() -> Self {
        Self {
            next_seq: 1,
            notes: Vec::new(),
            queue: Vec::new(),
        }
    }

    pub fn import_notes(&mut self, notes: &[ParsedNote], now_unix: u64) -> ImportOutcome {
        let mut imported_ids = Vec::new();
        let mut duplicate_ids = Vec::new();

        for parsed in notes {
            if let Some(existing) = self
                .notes
                .iter()
                .find(|n| n.chain_id == parsed.chain_id && n.commitment == parsed.commitment)
            {
                duplicate_ids.push(existing.id.clone());
                continue;
            }

            let seq = if self.next_seq == 0 { 1 } else { self.next_seq };
            self.next_seq = seq + 1;
            let id = format!("n_{seq:02}");

            let nullifier_hex = Zeroizing::new(hex::encode(parsed.secrets.nullifier_bytes()));
            let secret_hex = Zeroizing::new(hex::encode(parsed.secrets.secret_bytes()));

            self.notes.push(StoredNote {
                id: id.clone(),
                chain_id: parsed.chain_id,
                currency: parsed.currency.clone(),
                amount: parsed.amount.clone(),
                nullifier_hex,
                secret_hex,
                commitment: parsed.commitment,
                nullifier_hash: parsed.nullifier_hash,
                imported_at_unix: now_unix,
                leaf_index: None,
                subsequent_deposits: None,
                spent_state: NoteSpentState::Unknown,
            });
            imported_ids.push(id);
        }

        ImportOutcome {
            imported_ids,
            duplicate_ids,
        }
    }

    pub fn find_note(&self, id: &str) -> Option<&StoredNote> {
        self.notes.iter().find(|n| n.id == id)
    }

    pub fn find_note_mut(&mut self, id: &str) -> Option<&mut StoredNote> {
        self.notes.iter_mut().find(|n| n.id == id)
    }
}

pub fn seal_vault_with_key(
    data: &VaultData,
    key: &[u8; 32],
    kdf: VaultKdfParams,
    salt: [u8; 16],
    nonce: [u8; 24],
) -> Result<Vec<u8>, CoreError> {
    let header = VaultHeader {
        version: VAULT_VERSION,
        kdf,
        salt,
        nonce,
    };
    let header_bytes = header.encode();
    let plaintext =
        Zeroizing::new(serde_json::to_vec(data).map_err(|_| CoreError::VaultCorrupted)?);
    let cipher = XChaCha20Poly1305::new(Key::from_slice(key));
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plaintext,
                aad: &header_bytes,
            },
        )
        .map_err(|_| CoreError::VaultCorrupted)?;

    let mut out = Vec::with_capacity(VAULT_HEADER_LEN + ciphertext.len());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

pub fn open_vault_bytes(
    file_bytes: &[u8],
    password: &str,
) -> Result<(VaultHeader, Zeroizing<[u8; 32]>, VaultData), CoreError> {
    let header = VaultHeader::decode(file_bytes)?;
    let header_bytes = &file_bytes[..VAULT_HEADER_LEN];
    let ciphertext = &file_bytes[VAULT_HEADER_LEN..];

    let key = derive_vault_key(password, header.kdf, &header.salt)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(&*key));
    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                XNonce::from_slice(&header.nonce),
                Payload {
                    msg: ciphertext,
                    aad: header_bytes,
                },
            )
            .map_err(|_| CoreError::VaultDecryptionFailed)?,
    );
    let data: VaultData =
        serde_json::from_slice(&plaintext).map_err(|_| CoreError::VaultCorrupted)?;
    Ok((header, key, data))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_seal_open_deduplicate_and_detect_aad_tamper() {
        let kdf = VaultKdfParams::fast_for_tests();
        let salt = [0x11u8; 16];
        let nonce = [0x22u8; 24];
        let key = derive_vault_key("correct-horse-battery", kdf, &salt).unwrap();

        let note = ParsedNote::from_parts(
            1,
            "eth",
            "1",
            NoteSecrets::from_halves([0xAA; 31], [0xBB; 31]),
        )
        .unwrap();

        let mut vault = VaultData::new();
        let first = vault.import_notes(std::slice::from_ref(&note), 1_700_000_000);
        assert_eq!(first.imported_ids, vec!["n_01"]);
        let dup = vault.import_notes(std::slice::from_ref(&note), 1_700_000_001);
        assert!(dup.imported_ids.is_empty());
        assert_eq!(dup.duplicate_ids, vec!["n_01"]);

        let sealed = seal_vault_with_key(&vault, &key, kdf, salt, nonce).unwrap();
        let raw_note = note.encode_secret_note_string();
        assert!(
            !String::from_utf8_lossy(&sealed).contains(&raw_note.as_str()[20..]),
            "ciphertext must not leak plaintext note"
        );

        let (_, _, opened) = open_vault_bytes(&sealed, "correct-horse-battery").unwrap();
        assert_eq!(opened.notes.len(), 1);
        assert_eq!(
            opened.notes[0]
                .encode_secret_note_string()
                .unwrap()
                .as_str(),
            raw_note.as_str()
        );

        assert!(matches!(
            open_vault_bytes(&sealed, "wrong-password"),
            Err(CoreError::VaultDecryptionFailed)
        ));

        let mut tampered_header = sealed.clone();
        tampered_header[13] ^= 0x01;
        assert!(open_vault_bytes(&tampered_header, "correct-horse-battery").is_err());
    }
}
