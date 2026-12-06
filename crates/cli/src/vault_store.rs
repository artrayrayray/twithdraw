use crate::secret_input::{
    prompt_hidden, prompt_new_password, read_secret_from_file, SecretInputError,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::io::Write;
use std::path::{Path, PathBuf};
use tempfile::NamedTempFile;
use thiserror::Error;
use twithdraw_core::error::CoreError;
use twithdraw_core::vault::{
    derive_vault_key, open_vault_bytes, seal_vault_with_key, VaultData, VaultKdfParams,
};
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum VaultStoreError {
    #[error(transparent)]
    Core(#[from] CoreError),
    #[error(transparent)]
    SecretInput(#[from] SecretInputError),
    #[error("I/O error accessing vault: {0}")]
    Io(#[from] std::io::Error),
    #[error("no vault exists yet; import a note first")]
    VaultNotFound,
}

pub struct VaultSession {
    vault_path: PathBuf,
    kdf: VaultKdfParams,
    salt: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    pub data: VaultData,
}

impl VaultSession {
    pub fn open_existing(
        vault_path: &Path,
        password_file: Option<&Path>,
    ) -> Result<Self, VaultStoreError> {
        if !vault_path.is_file() {
            return Err(VaultStoreError::VaultNotFound);
        }
        let password = resolve_existing_password(password_file)?;
        let bytes = std::fs::read(vault_path)?;
        let (header, key, data) = open_vault_bytes(&bytes, password.as_str())?;
        Ok(Self {
            vault_path: vault_path.to_path_buf(),
            kdf: header.kdf,
            salt: header.salt,
            key,
            data,
        })
    }

    pub fn open_or_init(
        vault_path: &Path,
        password_file: Option<&Path>,
        default_kdf: VaultKdfParams,
    ) -> Result<Self, VaultStoreError> {
        if vault_path.is_file() {
            return Self::open_existing(vault_path, password_file);
        }
        let password = resolve_new_password(password_file)?;
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        let key = derive_vault_key(password.as_str(), default_kdf, &salt)?;
        Ok(Self {
            vault_path: vault_path.to_path_buf(),
            kdf: default_kdf,
            salt,
            key,
            data: VaultData::new(),
        })
    }

    pub fn save(&self) -> Result<(), VaultStoreError> {
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let encoded = seal_vault_with_key(&self.data, &self.key, self.kdf, self.salt, nonce)?;
        atomic_write_file(&self.vault_path, &encoded)?;
        Ok(())
    }

    pub fn rotate_password(
        &mut self,
        new_password: &str,
        kdf: VaultKdfParams,
    ) -> Result<(), VaultStoreError> {
        let mut new_salt = [0u8; 16];
        OsRng.fill_bytes(&mut new_salt);
        let new_key = derive_vault_key(new_password, kdf, &new_salt)?;
        self.kdf = kdf;
        self.salt = new_salt;
        self.key = new_key;
        self.save()
    }
}

pub fn atomic_write_file(target_path: &Path, contents: &[u8]) -> Result<(), std::io::Error> {
    let parent = target_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.write_all(contents)?;
    tmp.as_file().sync_all()?;
    tmp.persist(target_path).map_err(|e| e.error)?;
    Ok(())
}

fn resolve_existing_password(
    password_file: Option<&Path>,
) -> Result<Zeroizing<String>, SecretInputError> {
    match password_file {
        Some(path) => read_secret_from_file(path),
        None => prompt_hidden("Vault password: "),
    }
}

fn resolve_new_password(
    password_file: Option<&Path>,
) -> Result<Zeroizing<String>, SecretInputError> {
    match password_file {
        Some(path) => read_secret_from_file(path),
        None => prompt_new_password(),
    }
}
