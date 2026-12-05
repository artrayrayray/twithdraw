use std::io::BufRead;
use std::path::Path;
use thiserror::Error;
use zeroize::Zeroizing;

#[derive(Debug, Error)]
pub enum SecretInputError {
    #[error("failed to read secret input")]
    Io(#[from] std::io::Error),
    #[error("secret input cannot be empty")]
    EmptySecret,
    #[error("password confirmation did not match")]
    PasswordMismatch,
}

pub fn read_secret_from_reader<R: BufRead>(
    mut reader: R,
) -> Result<Zeroizing<String>, SecretInputError> {
    let mut raw = Zeroizing::new(String::new());
    reader.read_line(&mut raw)?;
    let trimmed = Zeroizing::new(raw.trim().to_string());
    if trimmed.is_empty() {
        return Err(SecretInputError::EmptySecret);
    }
    Ok(trimmed)
}

pub fn read_multiline_secrets_from_reader<R: BufRead>(
    reader: R,
) -> Result<Vec<Zeroizing<String>>, SecretInputError> {
    let mut items = Vec::new();
    for line_res in reader.lines() {
        let line = Zeroizing::new(line_res?);
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            items.push(Zeroizing::new(trimmed.to_string()));
        }
    }
    if items.is_empty() {
        return Err(SecretInputError::EmptySecret);
    }
    Ok(items)
}

pub fn read_secret_from_file(path: &Path) -> Result<Zeroizing<String>, SecretInputError> {
    let content = Zeroizing::new(std::fs::read_to_string(path)?);
    let trimmed = Zeroizing::new(content.trim().to_string());
    if trimmed.is_empty() {
        return Err(SecretInputError::EmptySecret);
    }
    Ok(trimmed)
}

pub fn read_multiline_secrets_from_file(
    path: &Path,
) -> Result<Vec<Zeroizing<String>>, SecretInputError> {
    let file = std::fs::File::open(path)?;
    let reader = std::io::BufReader::new(file);
    read_multiline_secrets_from_reader(reader)
}

pub fn prompt_hidden(prompt: &str) -> Result<Zeroizing<String>, SecretInputError> {
    let value = Zeroizing::new(rpassword::prompt_password(prompt)?);
    let trimmed = Zeroizing::new(value.trim().to_string());
    if trimmed.is_empty() {
        return Err(SecretInputError::EmptySecret);
    }
    Ok(trimmed)
}

pub fn prompt_new_password() -> Result<Zeroizing<String>, SecretInputError> {
    let first = prompt_hidden("Set vault password: ")?;
    let second = prompt_hidden("Confirm vault password: ")?;
    if first.as_str() != second.as_str() {
        return Err(SecretInputError::PasswordMismatch);
    }
    Ok(first)
}
