use crate::crypto::fr_to_b256;
use crate::crypto::pedersen::pedersen_hash;
use crate::error::CoreError;
use crate::registry::{find_pool, find_pool_by_address, PoolSpec};
use alloy_primitives::{Address, B256};
use ark_bn254::Fr;
use ark_ff::PrimeField;
use std::fmt;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct NoteSecrets {
    nullifier: [u8; 31],
    secret: [u8; 31],
}

impl fmt::Debug for NoteSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NoteSecrets([REDACTED])")
    }
}

impl NoteSecrets {
    pub fn from_halves(nullifier: [u8; 31], secret: [u8; 31]) -> Self {
        Self { nullifier, secret }
    }

    pub fn from_preimage(preimage: &[u8]) -> Result<Self, CoreError> {
        if preimage.len() != 62 {
            return Err(CoreError::InvalidNoteFormat);
        }
        let mut nullifier = [0u8; 31];
        let mut secret = [0u8; 31];
        nullifier.copy_from_slice(&preimage[..31]);
        secret.copy_from_slice(&preimage[31..]);
        Ok(Self { nullifier, secret })
    }

    pub fn preimage_zeroizing(&self) -> Zeroizing<[u8; 62]> {
        let mut out = Zeroizing::new([0u8; 62]);
        out[..31].copy_from_slice(&self.nullifier);
        out[31..].copy_from_slice(&self.secret);
        out
    }

    pub fn nullifier_bytes(&self) -> &[u8; 31] {
        &self.nullifier
    }

    pub fn secret_bytes(&self) -> &[u8; 31] {
        &self.secret
    }

    pub fn nullifier_fr(&self) -> Fr {
        Fr::from_le_bytes_mod_order(&self.nullifier)
    }

    pub fn secret_fr(&self) -> Fr {
        Fr::from_le_bytes_mod_order(&self.secret)
    }

    pub fn commitment_fr(&self) -> Fr {
        let pre = self.preimage_zeroizing();
        pedersen_hash(&*pre)
    }

    pub fn nullifier_hash_fr(&self) -> Fr {
        pedersen_hash(&self.nullifier)
    }

    pub fn commitment(&self) -> B256 {
        fr_to_b256(self.commitment_fr())
    }

    pub fn nullifier_hash(&self) -> B256 {
        fr_to_b256(self.nullifier_hash_fr())
    }
}

#[derive(Clone)]
pub struct ParsedNote {
    pub chain_id: u64,
    pub currency: String,
    pub amount: String,
    pub secrets: NoteSecrets,
    pub commitment: B256,
    pub nullifier_hash: B256,
}

impl fmt::Debug for ParsedNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "ParsedNote(tornado-{}-{}-{}-[REDACTED])",
            self.currency, self.amount, self.chain_id
        )
    }
}

impl fmt::Display for ParsedNote {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "tornado-{}-{}-{}-[REDACTED]",
            self.currency, self.amount, self.chain_id
        )
    }
}

impl ParsedNote {
    pub fn from_parts(
        chain_id: u64,
        currency: &str,
        amount: &str,
        secrets: NoteSecrets,
    ) -> Result<Self, CoreError> {
        let pool = find_pool(chain_id, currency, amount)?;
        let commitment = secrets.commitment();
        let nullifier_hash = secrets.nullifier_hash();
        Ok(Self {
            chain_id: pool.chain_id,
            currency: pool.currency.to_string(),
            amount: pool.amount.to_string(),
            secrets,
            commitment,
            nullifier_hash,
        })
    }

    pub fn parse(raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.trim();
        let parts: Vec<&str> = trimmed.splitn(5, '-').collect();
        if parts.len() != 5 || !parts[0].eq_ignore_ascii_case("tornado") {
            return Err(CoreError::InvalidNoteFormat);
        }
        let currency = parts[1];
        let amount = parts[2];
        let chain_id: u64 = parts[3].parse().map_err(|_| CoreError::InvalidNoteFormat)?;
        let hex_body = parts[4]
            .strip_prefix("0x")
            .or_else(|| parts[4].strip_prefix("0X"))
            .ok_or(CoreError::InvalidNoteFormat)?;
        if hex_body.len() != 124 {
            return Err(CoreError::InvalidNoteFormat);
        }
        let mut raw_bytes = Zeroizing::new([0u8; 62]);
        hex::decode_to_slice(hex_body, &mut *raw_bytes)
            .map_err(|_| CoreError::InvalidNoteFormat)?;
        let secrets = NoteSecrets::from_preimage(&*raw_bytes)?;
        Self::from_parts(chain_id, currency, amount, secrets)
    }

    pub fn parse_echoer_decrypted(chain_id: u64, raw: &str) -> Result<Self, CoreError> {
        let trimmed = raw.trim();
        if trimmed.to_ascii_lowercase().starts_with("tornado-") {
            return Self::parse(trimmed);
        }
        let (addr_part, preimage_part) = trimmed
            .split_once('-')
            .ok_or(CoreError::InvalidNoteFormat)?;
        let pool_addr: Address = addr_part
            .trim()
            .parse()
            .map_err(|_| CoreError::InvalidNoteFormat)?;
        let pool = find_pool_by_address(chain_id, pool_addr)?;
        let hex_body = preimage_part
            .trim()
            .strip_prefix("0x")
            .or_else(|| preimage_part.trim().strip_prefix("0X"))
            .ok_or(CoreError::InvalidNoteFormat)?;
        if hex_body.len() != 124 {
            return Err(CoreError::InvalidNoteFormat);
        }
        let mut raw_bytes = Zeroizing::new([0u8; 62]);
        hex::decode_to_slice(hex_body, &mut *raw_bytes)
            .map_err(|_| CoreError::InvalidNoteFormat)?;
        let secrets = NoteSecrets::from_preimage(&*raw_bytes)?;
        Self::from_parts(pool.chain_id, pool.currency, pool.amount, secrets)
    }

    pub fn pool(&self) -> Result<&'static PoolSpec, CoreError> {
        find_pool(self.chain_id, &self.currency, &self.amount)
    }

    pub fn encode_secret_note_string(&self) -> Zeroizing<String> {
        let pre = self.secrets.preimage_zeroizing();
        let hex_pre = Zeroizing::new(hex::encode(*pre));
        Zeroizing::new(format!(
            "tornado-{}-{}-{}-0x{}",
            self.currency,
            self.amount,
            self.chain_id,
            hex_pre.as_str()
        ))
    }
}

pub fn extract_notes_from_text(raw_text: &str) -> Result<Vec<ParsedNote>, CoreError> {
    let mut parsed = Vec::new();
    for line in raw_text.lines() {
        for token in line.split_whitespace() {
            let cleaned = token.trim_matches(|c: char| c == '"' || c == '\'' || c == ',');
            if cleaned.to_ascii_lowercase().starts_with("tornado-") {
                parsed.push(ParsedNote::parse(cleaned)?);
            }
        }
    }
    if parsed.is_empty() {
        return Err(CoreError::InvalidNoteFormat);
    }
    Ok(parsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_roundtrips_and_redacts_official_note_format() {
        let nullifier = [0x01u8; 31];
        let secret = [0x02u8; 31];
        let secrets = NoteSecrets::from_halves(nullifier, secret);
        let note = ParsedNote::from_parts(1, "ETH", "0.1", secrets).unwrap();

        let debug_str = format!("{note:?}");
        let display_str = format!("{note}");
        assert!(!debug_str.contains("010101"));
        assert!(!display_str.contains("020202"));
        assert!(display_str.contains("[REDACTED]"));

        let encoded = note.encode_secret_note_string();
        assert_eq!(
            encoded.as_str(),
            "tornado-eth-0.1-1-0x0101010101010101010101010101010101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202"
        );

        let reparsed = ParsedNote::parse(&encoded).unwrap();
        assert_eq!(reparsed.commitment, note.commitment);
        assert_eq!(reparsed.nullifier_hash, note.nullifier_hash);
        assert_eq!(reparsed.currency, "eth");
        assert_eq!(reparsed.amount, "0.1");
        assert_eq!(reparsed.chain_id, 1);

        let echoer_raw = format!(
            "0x12D66f87A04A9E220743712cE6d9bB1B5616B8Fc-0x{}",
            hex::encode(*note.secrets.preimage_zeroizing())
        );
        let from_echoer = ParsedNote::parse_echoer_decrypted(1, &echoer_raw).unwrap();
        assert_eq!(from_echoer.commitment, note.commitment);
        assert_eq!(from_echoer.nullifier_hash, note.nullifier_hash);
    }

    #[test]
    fn rejects_non_canonical_pool_or_bad_hex_in_note() {
        let bad_pool = "tornado-eth-0.01-1-0x0101010101010101010101010101010101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202";
        assert!(ParsedNote::parse(bad_pool).is_err());

        let missing_prefix = "tornado-eth-0.1-1-0101010101010101010101010101010101010101010101010101010101010102020202020202020202020202020202020202020202020202020202020202";
        assert!(ParsedNote::parse(missing_prefix).is_err());
    }
}
